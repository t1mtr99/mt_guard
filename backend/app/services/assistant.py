"""MEGU, the in-app assistant for staff.

MEGU is NOT a language model and not a trained AI. It recognises what is asked (a transaction or
user identifier, alerts, detection rules, an amount, help) with plain keyword rules in English,
French and Arabic, and answers ONLY from the platform's own records and current detection
settings, through the same services, permissions and bank isolation as the rest of the API.
When it cannot answer from data it says so; it never invents figures and never changes anything.

Answers are structured blocks; English templates with {placeholders} are translated by the
frontend dictionaries (same mechanism as the rest of the interface).
"""
from __future__ import annotations

import re
import unicodedata

from ..detection.rules import RULES, UNAVAILABLE
from ..errors import ApiError, not_found
from ..validation import cents_to_amount
from . import settings as settings_svc
from . import tenancy
from . import transactions as tx_svc
from . import users as users_svc

MAX_LEN = 500
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{1,63}")
_AMOUNT = re.compile(r"(?<![A-Za-z0-9])(\d{1,3}(?:[   .,]\d{3})+|\d+)(?:[.,](\d{1,2}))?(?![A-Za-z0-9])")

KEYWORDS = {
    "alerts": ("alert", "suspicious", "suspect", "flagged", "fraud", "alerte", "suspecte", "fraude", "signal",
               "تنبيه", "تنبيهات", "مشبوه", "مشبوهة", "احتيال", "خطر"),
    "rules": ("rule", "indicator", "red flag", "threshold", "explain", "how does", "how do", "detection", "règle", "regle",
              "indicateur", "seuil", "expliqu", "détection", "قاعدة", "قواعد", "مؤشر", "مؤشرات", "عتبة", "اشرح", "كيف"),
    "help": ("help", "what can you", "documentation", "aide", "que peux", "مساعدة", "ماذا تستطيع", "واش تقدر"),
}


def _norm(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).lower()
    return re.sub(r"[ً-ٰٟ]", "", t)  # Arabic diacritics


def _has(text: str, group: str) -> bool:
    return any(k in text for k in KEYWORDS[group])


def _text(t: str, **v) -> dict:
    return {"type": "text", "text": t, "vars": v}


def _link(label: str, href: str) -> dict:
    return {"label": label, "href": href}


# ------------------------------------------------------------------ answers

def _transaction(conn, tid: str, ctx: dict) -> dict:
    t = tx_svc.get_transaction(conn, tid, ctx["sensitive"], ctx["investigation"], bank=ctx["bank"])
    risk = t.get("risk")
    rows = [
        {"label": "Amount", "value": t["transaction_amount"], "kind": "money"},
        {"label": "Type", "value": t["transaction_type"], "kind": "ttype"},
        {"label": "Date", "value": f"{t['transaction_date']} {t['transaction_time'][:5]}", "kind": "text"},
        {"label": "Sender", "value": t["sender"].get("name") or t["sender"].get("user_id") or "—", "kind": "text"},
        {"label": "Receiver", "value": t["receiver"].get("name") or t["receiver"].get("user_id") or "—", "kind": "text"},
        {"label": "Decision", "value": t["transaction_status"], "kind": "txstatus"},
        {"label": "Lifecycle", "value": t["lifecycle"], "kind": "lifecycle"},
        {"label": "Risk", "value": risk["level"] if risk else None, "kind": "risk", "score": risk["score"] if risk else None},
    ]
    blocks = [_text("Transaction {id}", id=tid), {"type": "facts", "rows": rows}]
    status = None
    if not risk:
        blocks.append(_text("This transaction has not been scored by detection yet."))
    else:
        fired = sorted(risk["triggered_rules"], key=lambda r: -r.get("weight", 0))
        if fired:
            blocks.append(_text("Rules that fired ({n}), score {s}/100:", n=len(fired), s=risk["score"]))
            blocks.append({"type": "rules", "items": [{"code": r["rule"], "title": r["title"], "weight": r["weight"],
                                                       "reason": r.get("reason")} for r in fired[:6]]})
        else:
            blocks.append(_text("No detection rule fired for this transaction."))
        status = "alert" if risk["level"] in ("high", "critical") else ("success" if risk["level"] == "low" else None)
    a = conn.execute("SELECT alert_id, status FROM alert WHERE transaction_id = ?", (tid,)).fetchone()
    actions = [_link("Open the transaction", f"#/transactions/{tid}")]
    if a:
        blocks.append(_text("Alert #{n} is {st}.", n=a["alert_id"], st=a["status"].replace("_", " ")))
        actions.append(_link("Open the alert", f"#/alerts/{a['alert_id']}"))
    blocks.append({"type": "actions", "items": actions})
    return {"intent": "transaction", "ref": tid, "status": status, "blocks": blocks}


def _user(conn, uid: str, ctx: dict) -> dict:
    from .. import privacy
    if privacy.on() and privacy.is_person(conn, uid):  # every path of the assistant ends here: a buyer is answered like a missing account
        raise not_found("User")
    tenancy.user_visible(conn, uid, ctx["bank"])
    u = users_svc.get_user(conn, uid, ctx["sensitive"])
    ind = u["indicators"]
    rows = [
        {"label": "Name", "value": u["display_name"], "kind": "text"},
        {"label": "Type", "value": {"P": "Person", "ORG": "Organization"}.get(u["user_type"], "Details missing"), "kind": "text"},
        {"label": "Payments sent", "value": ind["sent_count"], "kind": "number"},
        {"label": "Average amount", "value": ind["avg_transaction_amount"], "kind": "money"},
        {"label": "Total sent", "value": ind["total_sent"], "kind": "money"},
        {"label": "Distinct devices", "value": ind["distinct_devices"], "kind": "number"},
        {"label": "Open alerts", "value": u["open_alerts"], "kind": "count-alert"},
    ]
    return {"intent": "user", "ref": uid, "status": "alert" if u["open_alerts"] else None,
            "blocks": [_text("User {id}", id=uid), {"type": "facts", "rows": rows},
                       {"type": "actions", "items": [_link("Open the profile", f"#/users/{uid}"),
                                                     _link("Their transactions", f"#/transactions?user_id={uid}")]}]}


def _alerts(conn, ctx: dict) -> dict:
    bank = ctx["bank"]
    where, params = "a.status IN ('new','investigating','escalated')", []
    if bank:
        where += f" AND {tenancy.TX_CLAUSE}"
        params.append(bank)
    counts = {r["risk_level"]: r["c"] for r in conn.execute(
        f'SELECT a.risk_level, COUNT(*) c FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id '
        f"WHERE {where} GROUP BY a.risk_level", params)}  # noqa: S608 - fixed clauses
    total = sum(counts.values())
    if not total:
        return {"intent": "alerts", "status": "success", "blocks": [
            _text("There are no open alerts."),
            _text("Alerts open when a transaction reaches the configured risk level; closed alerts stay in the Alert center."),
            {"type": "actions", "items": [_link("Alert center", "#/alerts")]}]}
    top = conn.execute(
        f"""SELECT a.alert_id, a.transaction_id, a.risk_level, a.risk_score, a.status, a.detected_at, t.transaction_amount
            FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id WHERE {where}
            ORDER BY CASE a.risk_level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, a.risk_score DESC, a.detected_at DESC
            LIMIT 5""", params).fetchall()  # noqa: S608
    rows = [{"label": lvl.capitalize(), "value": counts.get(lvl, 0), "kind": "count", "level": lvl}
            for lvl in ("critical", "high", "medium") if counts.get(lvl)]
    return {"intent": "alerts", "status": "alert" if counts.get("critical") or counts.get("high") else None, "blocks": [
        _text("{n} open alerts, by severity:", n=total),
        {"type": "facts", "rows": rows},
        _text("Most urgent:"),
        {"type": "alerts", "items": [{"alert_id": r["alert_id"], "transaction_id": r["transaction_id"], "level": r["risk_level"],
                                      "score": r["risk_score"], "status": r["status"], "detected_at": r["detected_at"],
                                      "amount": cents_to_amount(r["transaction_amount"])} for r in top]},
        {"type": "actions", "items": [_link("Alert center", "#/alerts?status=open")]}]}


def _thresholds(cfg: dict) -> list[dict]:
    return [
        {"label": "Large amount", "value": cfg["large_amount_dzd"], "kind": "money"},
        {"label": "High amount with little history", "value": cfg["new_sender_amount_dzd"], "kind": "money"},
        {"label": "Medium risk from", "value": cfg["level_medium"], "kind": "score"},
        {"label": "High risk from", "value": cfg["level_high"], "kind": "score"},
        {"label": "Critical risk from", "value": cfg["level_critical"], "kind": "score"},
    ]


def _rules(conn, text: str) -> dict:
    cfg = settings_svc.get_detection(conn)
    weights = cfg["weights"]
    picked = [r for r in RULES if r.code.replace("_", " ") in text or r.title.lower() in text]
    if len(picked) == 1:
        r = picked[0]
        w = int(weights.get(r.code, 0))
        return {"intent": "rule", "ref": r.code, "status": None, "blocks": [
            _text("{title}", title=r.title), _text(r.description),
            {"type": "facts", "rows": [{"label": "Points added when it fires", "value": w, "kind": "number"},
                                       {"label": "State", "value": "Active" if w > 0 else "Off", "kind": "text"}]},
            {"type": "actions", "items": [_link("Detection settings", "#/settings/detection")]}]}
    active = [{"code": r.code, "title": r.title, "weight": int(weights.get(r.code, 0)), "reason": r.description}
              for r in RULES if int(weights.get(r.code, 0)) > 0]
    active.sort(key=lambda x: -x["weight"])
    return {"intent": "rules", "status": None, "blocks": [
        _text("Detection is rule-based and explainable: each rule that fires adds its points to a 0-100 score. "
              "{n} rules are active with the current settings (version {v}).", n=len(active), v=settings_svc.current_version(conn)),
        {"type": "rules", "items": active},
        _text("Current thresholds:"),
        {"type": "facts", "rows": _thresholds(cfg)},
        _text("Not covered by the data available: {list}.", list="; ".join(u["indicator"] for u in UNAVAILABLE)),
        {"type": "actions", "items": [_link("Fraud & risk", "#/risk")]}]}


def _amount(conn, cents: int) -> dict:
    cfg = settings_svc.get_detection(conn)
    large = int(round(cfg["large_amount_dzd"] * 100))
    newsender = int(round(cfg["new_sender_amount_dzd"] * 100))
    band = int(round(large * cfg["structuring_band"]))
    w = cfg["weights"]
    rows = [{"label": "Amount", "value": cents_to_amount(cents), "kind": "money"},
            {"label": "Large amount threshold", "value": cfg["large_amount_dzd"], "kind": "money"}]
    blocks = [_text("An amount on its own is not a risk score: most rules compare it with the sender's history. "
                    "With the current settings:"), {"type": "facts", "rows": rows}]
    notes = []
    if cents >= large and w.get("large_amount", 0):
        notes.append({"text": "It reaches the large-amount threshold: “Large amount” would add {p} points.", "vars": {"p": w["large_amount"]}})
    if cents >= newsender and w.get("new_sender_high_amount", 0):
        notes.append({"text": "From a sender with fewer than {h} payments, “High amount, little history” would add {p} points.",
                      "vars": {"h": cfg["min_history"], "p": w["new_sender_high_amount"]}})
    if band <= cents < large and w.get("structuring", 0):
        notes.append({"text": "It is just under the threshold: {c} such payments on the same day would be flagged as possible structuring.",
                      "vars": {"c": cfg["structuring_count"]}})
    if not notes:
        notes.append({"text": "It does not reach any fixed amount threshold. History-based rules (deviation from the sender's "
                              "average, above their maximum) can still fire.", "vars": {}})
    blocks.append({"type": "list", "items": notes})
    status = "alert" if cents >= large else None
    return {"intent": "amount", "status": status, "blocks": blocks}


def _help(fallback: bool = False) -> dict:
    blocks = []
    if fallback:
        blocks.append(_text("I could not match this question to the platform's data."))
    blocks += [
        _text("I answer from this platform's records and current detection settings. You can ask me:"),
        {"type": "list", "items": [
            {"text": "a transaction ID, to see its risk score and the rules that fired", "vars": {}},
            {"text": "a user ID, to see their activity and open alerts", "vars": {}},
            {"text": "“open alerts”, to see what needs review first", "vars": {}},
            {"text": "“detection rules” or a rule name, to see how scores are built", "vars": {}},
            {"text": "an amount in DZD, to see which thresholds it reaches", "vars": {}}]},
        _text("I am not a trained AI model and I never change data: decisions stay with you."),
    ]
    return {"intent": "help" if not fallback else "unknown", "status": None, "blocks": blocks}


# ------------------------------------------------------------------ entry point

def _parse_amount(text: str) -> int | None:
    best = None
    for m in _AMOUNT.finditer(text):
        whole = re.sub(r"[   .,]", "", m.group(1))
        if not whole.isdigit() or len(whole) > 13:
            continue
        cents = int(whole) * 100 + (int((m.group(2) or "0").ljust(2, "0")) if m.group(2) else 0)
        if best is None or cents > best:
            best = cents
    return best


def answer(conn, message: str, ctx: dict) -> dict:
    """ctx: {"bank": str|None, "sensitive": bool, "investigation": bool}"""
    if not isinstance(message, str) or not message.strip():
        raise ApiError(422, "validation_error", "Type a question.", {"message": "Required."})
    if len(message) > MAX_LEN:
        raise ApiError(422, "validation_error", f"Keep questions under {MAX_LEN} characters.", {"message": "Too long."})
    text = _norm(message.strip())

    # 1. identifiers that exist (and are visible to this user): transactions first, then users
    for token in _ID.findall(message):
        if token.isdigit() and len(token) < 6:
            continue  # small numbers are amounts or alert numbers, not identifiers
        if conn.execute('SELECT 1 FROM "transaction" WHERE transaction_id = ?', (token,)).fetchone():
            try:
                return _transaction(conn, token, ctx)
            except ApiError:
                pass  # other bank: answered as unknown, existence not revealed
        if conn.execute('SELECT 1 FROM "user" WHERE user_id = ?', (token,)).fetchone():
            try:
                return _user(conn, token, ctx)
            except ApiError:
                pass
    cents = _parse_amount(text)
    currency = re.search(r"\b(dzd|da|dinars?)\b|دج|دينار", text)
    if cents and (currency or cents >= 100_000) and not _has(text, "alerts"):
        return _amount(conn, cents)  # "is 1 500 000 DZD risky?" (a small bare number, e.g. "30 days", is not an amount)
    if _has(text, "alerts"):
        return _alerts(conn, ctx)
    if _has(text, "rules") or any(r.title.lower() in text or r.code.replace("_", " ") in text for r in RULES):
        return _rules(conn, text)
    if _has(text, "help"):
        return _help()
    if cents and cents >= 100 and currency:
        return _amount(conn, cents)
    return _help(fallback=True)

