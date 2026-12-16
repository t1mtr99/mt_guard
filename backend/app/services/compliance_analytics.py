"""Compliance reporting: every figure is a COUNT / SUM over the database, scoped to the caller's
bank. Nothing is estimated; an empty platform shows zeros."""
from __future__ import annotations

from datetime import timedelta

from .. import privacy
from ..security import now_utc
from . import customer_risk
from .tenancy import TX_CLAUSE


def _d(days: int) -> str:
    return (now_utc() - timedelta(days=days)).date().isoformat()


def overview(conn, bank: str | None) -> dict:
    ub = ' AND u.bank_id = ?' if bank else ''
    bp = [bank] if bank else []
    cur, prev = _d(30), _d(60)

    kyc = {}
    for r in conn.execute(f'SELECT c.case_type, c.status, COUNT(*) n FROM kyc_case c JOIN "user" u ON u.user_id = c.user_id '
                          f'WHERE 1=1{ub} GROUP BY c.case_type, c.status', bp):  # noqa: S608 - fixed clause
        kyc.setdefault(r["case_type"], {})[r["status"]] = r["n"]
    customers = {r["t"]: r["n"] for r in conn.execute(
        f"""SELECT CASE WHEN EXISTS (SELECT 1 FROM org_user o WHERE o.user_id = u.user_id) THEN 'KYB'
                        WHEN EXISTS (SELECT 1 FROM p_user p WHERE p.user_id = u.user_id) THEN 'KYC' ELSE 'none' END t, COUNT(*) n
            FROM "user" u WHERE 1=1{ub} GROUP BY t""", bp)}  # noqa: S608
    decided = conn.execute(
        f"""SELECT SUM(c.status = 'VERIFIED') v, SUM(c.status = 'REJECTED') r,
                   AVG((julianday(c.decided_at) - julianday(c.submitted_at)) * 24) h
            FROM kyc_case c JOIN "user" u ON u.user_id = c.user_id WHERE c.decided_at >= ?{ub}""", [cur] + bp).fetchone()  # noqa: S608
    hits = {f"{r['list_type']}:{r['status']}": r["n"] for r in conn.execute(
        f"""SELECT h.list_type, h.status, COUNT(*) n FROM screening_hit h JOIN kyc_case c ON c.case_id = h.case_id
            JOIN "user" u ON u.user_id = c.user_id WHERE 1=1{ub} GROUP BY h.list_type, h.status""", bp)}  # noqa: S608
    screening_status = {r["s"]: r["n"] for r in conn.execute(
        f'SELECT c.screening_status s, COUNT(*) n FROM kyc_case c JOIN "user" u ON u.user_id = c.user_id WHERE 1=1{ub} GROUP BY s', bp)}  # noqa: S608

    fby = {}
    for r in conn.execute(f'SELECT f.pattern, f.status, COUNT(*) n FROM aml_finding f JOIN "user" u ON u.user_id = f.user_id '
                          f'WHERE 1=1{ub} GROUP BY f.pattern, f.status', bp):  # noqa: S608
        fby.setdefault(r["pattern"], {})[r["status"]] = r["n"]
    fper = conn.execute(f"""SELECT SUM(f.detected_at >= ?) cur, SUM(f.detected_at >= ? AND f.detected_at < ?) prev
                            FROM aml_finding f JOIN "user" u ON u.user_id = f.user_id WHERE 1=1{ub}""", [cur, prev, cur] + bp).fetchone()  # noqa: S608
    open_sev = {r["severity"]: r["n"] for r in conn.execute(
        f"""SELECT f.severity, COUNT(*) n FROM aml_finding f JOIN "user" u ON u.user_id = f.user_id
            WHERE f.status IN ('open', 'investigating', 'escalated'){ub} GROUP BY f.severity""", bp)}  # noqa: S608

    tw, tp = (f" AND {TX_CLAUSE}", [bank]) if bank else ("", [])
    alerts = {r["status"]: r["n"] for r in conn.execute(
        f'SELECT a.status, COUNT(*) n FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id WHERE 1=1{tw} GROUP BY a.status', tp)}  # noqa: S608
    cf, fp = alerts.get("confirmed_fraud", 0), alerts.get("false_positive", 0)
    aper = conn.execute(f"""SELECT SUM(substr(a.detected_at,1,10) >= ?) cur, SUM(substr(a.detected_at,1,10) >= ? AND substr(a.detected_at,1,10) < ?) prev
                            FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id WHERE 1=1{tw}""",
                        [cur, prev, cur] + tp).fetchone()  # noqa: S608
    txr = {}
    for r in conn.execute(f"""SELECT ra.risk_level l, SUM(t.transaction_date >= ?) cur, SUM(t.transaction_date >= ? AND t.transaction_date < ?) prev
                              FROM risk_assessment ra JOIN "transaction" t ON t.transaction_id = ra.transaction_id WHERE 1=1{tw}
                              GROUP BY ra.risk_level""", [cur, prev, cur] + tp):  # noqa: S608
        txr[r["l"]] = {"current_30d": r["cur"] or 0, "previous_30d": r["prev"] or 0}

    return {
        "verification": {"by_type": kyc, "customers_by_type": customers,
                         "decided_30d": {"verified": decided["v"] or 0, "rejected": decided["r"] or 0,
                                         "avg_hours_to_decision": round(decided["h"], 1) if decided["h"] is not None else None}},
        "screening": {"hits": hits, "case_status": screening_status,
                      "active_lists": [dict(r) for r in conn.execute(
                          "SELECT list_type, name, version_label, entry_count, loaded_at FROM screening_list WHERE is_active = 1")]},
        "aml": {"by_pattern": fby, "open_by_severity": open_sev,
                "detected": {"current_30d": fper["cur"] or 0, "previous_30d": fper["prev"] or 0}},
        "customer_risk": customer_risk.distribution(conn, bank),
        "investigations": {"alerts_by_status": alerts,
                           "detected": {"current_30d": aper["cur"] or 0, "previous_30d": aper["prev"] or 0}},
        "detection_performance": {"confirmed_fraud": cf, "false_positive": fp,
                                  "precision": round(cf / (cf + fp), 3) if cf + fp else None,
                                  "note": "Share of reviewed alerts confirmed as fraud; undefined until alerts are closed."},
        "transaction_risk": txr,
    }


def risk_rows(conn, bank: str | None):
    q = """SELECT a.user_id, COALESCE(o.commercial_name, p.first_name || ' ' || p.last_name) name, a.level, a.score, a.policy_version,
                  a.assessed_at, c.status verification, c.reviewer_risk_level
           FROM customer_risk_assessment a
           JOIN (SELECT user_id, MAX(assessment_id) m FROM customer_risk_assessment GROUP BY user_id) l ON l.m = a.assessment_id
           JOIN "user" u ON u.user_id = a.user_id LEFT JOIN p_user p ON p.user_id = a.user_id LEFT JOIN org_user o ON o.user_id = a.user_id
           LEFT JOIN kyc_case c ON c.user_id = a.user_id"""
    q += " WHERE 1 = 1" + (" AND u.bank_id = ?" if bank else "") + (" AND p.user_id IS NULL" if privacy.on() else "")
    q += " ORDER BY a.score DESC, a.user_id"
    return conn.execute(q, [bank] if bank else []).fetchall()
