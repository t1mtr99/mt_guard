"""MEGU tools: the ONLY way MEGU (rule engine or language model) reads the database.

Every tool is read-only, calls the platform's existing services, and is scoped by the CALLER,
an immutable `Principal` built on the server from the authenticated session:

    staff     role admin / analyst / viewer, platform-wide (bank=None) or bank staff (bank=<id>)
              - same permission table as the API (security.PERMISSIONS)
              - same bank isolation (tenancy) and the same sensitive-field masking
    customer  person (P) or company (ORG) of the customer portal
              - only their own payments, summary, limits; companies also their payment requests

Identity is never a tool argument: a tool cannot be asked to act "as" another user, bank or
customer, whatever the question or the language model says. Arguments are validated identifiers
and bounded numbers; no SQL text, column name or sort expression is ever taken from them.
A record outside the caller's scope is reported exactly like a record that does not exist.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..errors import ApiError
from ..validation import cents_to_amount
from . import assistant as rules_engine
from . import customers as customers_svc
from . import payment_requests as pr_svc
from . import portal as portal_svc
from . import tenancy
from .. import timeutil
from . import transactions as tx_svc

ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{1,63}")
TX_STATUSES = ("APPROVED", "REVIEW", "REJECTED", "BLOCKED")
RISK_LEVELS = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Principal:
    kind: str                      # 'staff' | 'customer'
    role: str | None = None        # staff: admin / analyst / viewer
    bank: str | None = None        # staff: None = platform-wide; customer: their bank (informational)
    account_id: int | None = None  # staff account
    user_id: str | None = None     # customer
    user_type: str | None = None   # customer: 'P' or 'ORG'
    perms: frozenset = frozenset()

    def can(self, perm: str) -> bool:
        return perm in self.perms

    @property
    def ctx(self) -> dict:  # what the staff rule engine expects
        return {"bank": self.bank, "sensitive": self.can("sensitive:read"), "investigation": self.can("investigation:read")}

    def describe(self) -> str:
        if self.kind == "customer":
            return ("a business customer (company account) of the customer portal" if self.user_type == "ORG"
                    else "an individual customer of the customer portal")
        scope = f"staff of bank {self.bank} (sees only that bank's records)" if self.bank else "platform staff (all banks)"
        return {"admin": "an administrator", "analyst": "a financial analyst",
                "viewer": "a read-only employee"}.get(self.role, "a staff member") + ", " + scope


def staff_principal(account: dict) -> Principal:
    from ..security import PERMISSIONS, PLATFORM_ONLY
    bank = account.get("bank_id")
    perms = {p for p, roles in PERMISSIONS.items() if account["role"] in roles and not (bank and p in PLATFORM_ONLY)}
    return Principal("staff", role=account["role"], bank=bank, account_id=account["account_id"], perms=frozenset(perms))


def customer_principal(conn, customer: dict) -> Principal:
    from . import users as users_svc
    return Principal("customer", bank=customer.get("bank_id"), user_id=customer["user_id"],
                     user_type=users_svc.type_of(conn, customer["user_id"]))


# ------------------------------------------------------------------ argument checks

class ToolArgError(ValueError):
    pass


def _id(args: dict, key: str) -> str:
    v = args.get(key)
    if not isinstance(v, str) or not ID_RE.fullmatch(v.strip()):
        raise ToolArgError(f"'{key}' must be an identifier (letters, digits, - _ . :).")
    return v.strip()


def _opt_choice(args: dict, key: str, choices) -> str | None:
    v = args.get(key)
    if v in (None, ""):
        return None
    if not isinstance(v, str):
        raise ToolArgError(f"'{key}' must be one of {', '.join(choices)}.")
    for c in choices:
        if v.strip().lower() == c.lower():
            return c
    raise ToolArgError(f"'{key}' must be one of {', '.join(choices)}.")


def _opt_date(args: dict, key: str) -> str | None:
    v = args.get(key)
    if v in (None, ""):
        return None
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v.strip()):
        raise ToolArgError(f"'{key}' must be a date YYYY-MM-DD.")
    return v.strip()


def _limit(args: dict, default=5, top=10) -> int:
    v = args.get("limit", default)
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise ToolArgError("'limit' must be a whole number.") from None
    return max(1, min(top, v))


def _not_found(what: str, ref: str) -> dict:
    return {"intent": "not_found", "ref": None, "status": None,
            "blocks": [rules_engine._text("No " + what + " {id} that you can access.", id=ref)]}


def _private(conn, uid: str) -> bool:
    """Bank privacy: for staff, an individual buyer is answered like an account that does not exist."""
    from .. import privacy
    return privacy.on() and privacy.is_person(conn, uid)


# ------------------------------------------------------------------ staff tools

def t_get_transaction(conn, p: Principal, args: dict) -> dict:
    tid = _id(args, "transaction_id")
    try:
        return rules_engine._transaction(conn, tid, p.ctx)
    except ApiError:
        return _not_found("transaction", tid)  # other bank or missing: same answer


def t_get_user(conn, p: Principal, args: dict) -> dict:
    uid = _id(args, "user_id")
    if _private(conn, uid):
        return _not_found("user", uid)
    try:
        return rules_engine._user(conn, uid, p.ctx)
    except ApiError:
        return _not_found("user", uid)


def t_open_alerts(conn, p: Principal, args: dict) -> dict:
    return rules_engine._alerts(conn, p.ctx)


def t_my_assigned_alerts(conn, p: Principal, args: dict) -> dict:
    from . import alerts as alerts_svc
    res = alerts_svc.list_alerts(conn, {"status": "open", "assigned": "me", "_me": p.account_id,
                                        "page_size": _limit(args, 10, 10), "sort": "-score"}, bank=p.bank)
    if not res["total"]:
        return {"intent": "assigned", "status": "success", "blocks": [
            rules_engine._text("No open alert is assigned to you."),
            {"type": "actions", "items": [rules_engine._link("Alert center", "#/alerts?status=open")]}]}
    return {"intent": "assigned", "status": "alert" if any(a["risk_level"] in ("high", "critical") for a in res["items"]) else None,
            "blocks": [rules_engine._text("{n} open alerts are assigned to you:", n=res["total"]) if res["total"] > 1 else
                       rules_engine._text("One open alert is assigned to you:"),
                       {"type": "alerts", "items": [{"alert_id": a["alert_id"], "transaction_id": a["transaction_id"],
                                                     "level": a["risk_level"], "score": a["risk_score"], "status": a["status"],
                                                     "detected_at": a["detected_at"], "amount": a["transaction_amount"]}
                                                    for a in res["items"]]},
                       {"type": "actions", "items": [rules_engine._link("Alert center", "#/alerts?assigned=me")]}]}


def t_search_transactions(conn, p: Principal, args: dict) -> dict:
    flt = {"page_size": _limit(args, 5, 10), "sort": "-datetime"}
    st = _opt_choice(args, "status", TX_STATUSES)
    risk = _opt_choice(args, "risk_level", RISK_LEVELS)
    if st:
        flt["status"] = st
    if risk:
        flt["risk"] = risk
    for k in ("date_from", "date_to"):
        d = _opt_date(args, k)
        if d:
            flt[k] = d
    if args.get("user_id"):
        uid = _id(args, "user_id")
        from .. import privacy
        if privacy.on():  # the list itself has no account filter for staff: say so instead of answering something else
            return {"intent": "search", "status": None, "blocks": [rules_engine._text(
                "Transactions cannot be searched by account: individual buyers are private.")]}
        try:
            tenancy.user_visible(conn, uid, p.bank)
        except ApiError:
            return _not_found("user", uid)
        flt["user_id"] = uid
    if args.get("min_amount_dzd") not in (None, ""):
        try:
            flt["amount_min"] = str(max(0, float(args["min_amount_dzd"])))
        except (TypeError, ValueError):
            raise ToolArgError("'min_amount_dzd' must be a number.") from None
    res = tx_svc.list_transactions(conn, flt, bank=p.bank)
    rows = [{"label": it["transaction_id"], "value": it["transaction_amount"], "kind": "money",
             "note": f"{it['transaction_date']} · {it['transaction_status']}" +
                     (f" · {it['risk']['level']}" if it.get("risk") else "")} for it in res["items"]]
    href = "#/transactions" + ("?" + "&".join(f"{k}={v}" for k, v in flt.items() if k in ("status", "risk", "user_id")) if any(
        k in flt for k in ("status", "risk", "user_id")) else "")
    blocks = [rules_engine._text("{n} matching transactions, {total} DZD in total. Latest:", n=res["total"], total=res["total_amount"])
              if res["total"] != 1 else rules_engine._text("One matching transaction, {total} DZD:", total=res["total_amount"])]
    if rows:
        blocks.append({"type": "facts", "rows": rows})
    blocks.append({"type": "actions", "items": [rules_engine._link("Open the list", href)]})
    return {"intent": "search", "status": None, "blocks": blocks}


def t_detection_rules(conn, p: Principal, args: dict) -> dict:
    rule = args.get("rule")
    text = rules_engine._norm(rule) if isinstance(rule, str) and len(rule) <= 80 else ""
    return rules_engine._rules(conn, text)


def t_check_amount(conn, p: Principal, args: dict) -> dict:
    try:
        v = float(args.get("amount_dzd"))
    except (TypeError, ValueError):
        raise ToolArgError("'amount_dzd' must be a number.") from None
    if not 0 < v < 1e11:
        raise ToolArgError("'amount_dzd' is out of range.")
    return rules_engine._amount(conn, int(round(v * 100)))


# ------------------------------------------------------------------ customer tools (own data only)

C_LINKS = {"history": "#/history", "receive": "#/receive", "profile": "#/profile", "pay": "#/pay"}


def t_my_summary(conn, p: Principal, args: dict) -> dict:
    s = portal_svc.summary(conn, p.user_id)
    prof = customers_svc.profile(conn, p.user_id)
    rows = [{"label": "Account", "value": prof["display_name"], "kind": "text"},
            {"label": "Payments sent", "value": s["sent_count"], "kind": "number"},
            {"label": "Approved amount sent", "value": s["sent_approved_amount"], "kind": "money"},
            {"label": "Payments received", "value": s["received_count"], "kind": "number"},
            {"label": "Amount received", "value": s["received_amount"], "kind": "money"},
            {"label": "On hold for review", "value": s["on_hold"], "kind": "count-alert"},
            {"label": "Declined", "value": s["declined"], "kind": "number"}]
    return {"intent": "my_summary", "status": "alert" if s["on_hold"] else None,
            "blocks": [rules_engine._text("Your account at a glance:"), {"type": "facts", "rows": rows},
                       {"type": "actions", "items": [rules_engine._link("Payment history", C_LINKS["history"])]}]}


def _cust_row(it: dict) -> dict:
    return {"label": it["reference"], "value": it["amount"], "kind": "money",
            "note": f"{it['date']} · " + ("↑" if it["direction"] == "sent" else "↓") +
                    (f" · {it['status']}" if it.get("status") else "") +
                    (f" · {it['counterparty']['name']}" if it.get("counterparty") and it["counterparty"].get("name") else "")}


def t_my_payments(conn, p: Principal, args: dict) -> dict:
    flt = {"page_size": _limit(args, 5, 10)}
    d = _opt_choice(args, "direction", ("sent", "received"))
    st = _opt_choice(args, "status", TX_STATUSES)
    if d:
        flt["direction"] = d
    if st:
        flt["status"] = st
    res = portal_svc.history(conn, p.user_id, flt)
    if not res["total"]:
        return {"intent": "my_payments", "status": None, "blocks": [rules_engine._text("No payment matches."),
                {"type": "actions", "items": [rules_engine._link("Payment history", C_LINKS["history"])]}]}
    return {"intent": "my_payments", "status": None, "blocks": [
        rules_engine._text("{n} payments match. Latest:", n=res["total"]) if res["total"] > 1 else
        rules_engine._text("One payment matches:"),
        {"type": "facts", "rows": [_cust_row(it) for it in res["items"]]},
        {"type": "actions", "items": [rules_engine._link("Payment history", C_LINKS["history"])]}]}


def t_my_payment(conn, p: Principal, args: dict) -> dict:
    ref = _id(args, "reference")
    try:
        it = portal_svc.result(conn, p.user_id, ref)
    except ApiError:
        return _not_found("payment", ref)  # someone else's payment: same as missing
    rows = [{"label": "Amount", "value": it["amount"], "kind": "money"},
            {"label": "Direction", "value": "Sent" if it["direction"] == "sent" else "Received", "kind": "text"},
            {"label": "Date", "value": f"{it['date']} {(it['time'] or '')[:5]}", "kind": "text"},
            {"label": "Counterparty", "value": (it.get("counterparty") or {}).get("name") or "—", "kind": "text"}]
    if it.get("status"):
        rows.append({"label": "Decision", "value": it["status"], "kind": "txstatus"})
    blocks = [rules_engine._text("Payment {id}", id=ref), {"type": "facts", "rows": rows}]
    msg = it.get("message")
    if isinstance(msg, dict):  # the same customer wording as the payment result page
        blocks += [rules_engine._text(msg["title"]), rules_engine._text(msg["text"])]
    blocks.append({"type": "actions", "items": [rules_engine._link("Open the payment", f"#/payments/{ref}")]})
    st = it.get("status")
    return {"intent": "my_payment", "ref": ref, "status": "alert" if st in ("REVIEW", "BLOCKED", "REJECTED") else
            ("success" if st == "APPROVED" else None), "blocks": blocks}


def t_my_limits(conn, p: Principal, args: dict, cfg=None) -> dict:
    today = timeutil.now(cfg.timezone).date().isoformat()
    r = conn.execute("""SELECT COUNT(*) n, COALESCE(SUM(transaction_amount), 0) v FROM "transaction"
                        WHERE sender_id = ? AND transaction_date = ? AND transaction_status NOT IN ('BLOCKED', 'REJECTED')""",
                     (p.user_id, today)).fetchone()
    rows = [{"label": "Daily amount limit", "value": cfg.portal_daily_amount / 100, "kind": "money"},
            {"label": "Used today", "value": cents_to_amount(r["v"]), "kind": "money"},
            {"label": "Remaining today", "value": cents_to_amount(max(0, cfg.portal_daily_amount - r["v"])), "kind": "money"},
            {"label": "Payments today", "value": f"{r['n']} / {cfg.portal_daily_count}", "kind": "text"},
            {"label": "Maximum per payment", "value": cfg.portal_max_amount / 100, "kind": "money"},
            {"label": "Code required from", "value": cfg.portal_stepup_amount / 100, "kind": "money"}]
    return {"intent": "my_limits", "status": None, "blocks": [rules_engine._text("Your payment limits:"),
                                                              {"type": "facts", "rows": rows}]}


def t_my_payment_requests(conn, p: Principal, args: dict, cfg=None) -> dict:
    res = pr_svc.list_mine(conn, {"user_id": p.user_id}, cfg.timezone)
    items = res["items"][:_limit(args, 5, 10)]
    if not items:
        return {"intent": "my_requests", "status": None, "blocks": [rules_engine._text("You have no payment requests yet."),
                {"type": "actions", "items": [rules_engine._link("Receive a payment", C_LINKS["receive"])]}]}
    rows = [{"label": r["reference"], "value": r["amount"], "kind": "money",
             "note": r["status"] + (f" · {r['paid_by']}" if r.get("paid_by") else "")} for r in items]
    return {"intent": "my_requests", "status": None, "blocks": [
        rules_engine._text("Your latest payment requests:"), {"type": "facts", "rows": rows},
        {"type": "actions", "items": [rules_engine._link("Receive a payment", C_LINKS["receive"])]}]}


# ------------------------------------------------------------------ compliance (KYC/KYB, screening, AML, customer risk)

def t_customer_compliance(conn, p: Principal, args: dict) -> dict:
    from . import customer_risk, kyc
    uid = _id(args, "user_id")
    if _private(conn, uid) or not conn.execute('SELECT 1 FROM "user" WHERE user_id = ?', (uid,)).fetchone():
        return _not_found("user", uid)
    try:
        tenancy.user_visible(conn, uid, p.bank)
    except ApiError:
        return _not_found("user", uid)
    c = kyc.get_case(conn, uid)
    latest = customer_risk.latest(conn, uid)
    findings = conn.execute("SELECT COUNT(*) FROM aml_finding WHERE user_id = ? AND status IN ('open','investigating','escalated')",
                            (uid,)).fetchone()[0]
    rows = [{"label": "Verification", "value": (c["case_type"] + " · " + c["status"]) if c else "Not started", "kind": "text"}]
    if c:
        rows += [{"label": "Identity matching", "value": c["identity_check"], "kind": "text"},
                 {"label": "Documents", "value": c["document_check"], "kind": "text"},
                 {"label": "Screening", "value": c["screening_status"], "kind": "text"},
                 {"label": "Reviewer's risk", "value": c["reviewer_risk_level"] or "—", "kind": "text"}]
    rows += [{"label": "Automated customer risk", "value": f"{latest['level']} ({latest['score']}/100)" if latest else "Not assessed yet",
              "kind": "text"},
             {"label": "Open AML findings", "value": findings, "kind": "count-alert"}]
    blocks = [rules_engine._text("Compliance of {id}", id=uid), {"type": "facts", "rows": rows}]
    if latest and latest["contributions"]:
        blocks.append(rules_engine._text("What drives the automated risk:"))
        blocks.append({"type": "list", "items": [{"text": "{g}: {i} (+{n})", "vars": {"g": x["group"], "i": x["indicator"], "n": x["points"]}}
                                                 for x in latest["contributions"]]})
    blocks.append(rules_engine._text("The automated level and the reviewer's decision are kept separate."))
    blocks.append({"type": "actions", "items": [rules_engine._link("Open the verification", f"#/compliance/cases/{uid}")]})
    high = (latest and latest["level"] in ("HIGH", "CRITICAL")) or (c and c["screening_status"] in ("potential_match", "confirmed_match"))
    return {"intent": "compliance", "ref": uid, "status": "alert" if high else None, "blocks": blocks}


def t_compliance_overview(conn, p: Principal, args: dict) -> dict:
    from . import compliance_analytics
    ov = compliance_analytics.overview(conn, p.bank)
    ver = ov["verification"]["by_type"]
    open_cases = sum(v.get("IN_REVIEW", 0) + v.get("NEEDS_REVIEW", 0) for v in ver.values())
    needs = sum(v.get("NEEDS_REVIEW", 0) for v in ver.values())
    pend = sum(n for k, n in ov["screening"]["hits"].items() if k.endswith(":potential"))
    sev = ov["aml"]["open_by_severity"]
    rows = [{"label": "Verifications to review", "value": open_cases, "kind": "count-alert"},
            {"label": "of which flagged", "value": needs, "kind": "count-alert"},
            {"label": "Screening matches to review", "value": pend, "kind": "count-alert"},
            {"label": "Open AML findings (high)", "value": sev.get("high", 0), "kind": "count-alert"},
            {"label": "Open AML findings (medium / low)", "value": sev.get("medium", 0) + sev.get("low", 0), "kind": "number"}]
    dist = ov["customer_risk"]
    names = {"CRITICAL": "Customers at critical risk", "HIGH": "Customers at high risk", "MEDIUM": "Customers at medium risk",
             "LOW": "Customers at low risk"}
    rows += [{"label": names[lvl], "value": dist.get(lvl, 0), "kind": "number"} for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
    blocks = [rules_engine._text("Compliance work in your scope:"), {"type": "facts", "rows": rows}]
    if not ov["screening"]["active_lists"]:
        blocks.append(rules_engine._text("No sanctions list is loaded: screening results are “not screened”, never “clear”."))
    blocks.append({"type": "actions", "items": [rules_engine._link("Compliance", "#/compliance")]})
    return {"intent": "compliance_overview", "status": "alert" if needs or pend or sev.get("high") else None, "blocks": blocks}


def t_aml_findings(conn, p: Principal, args: dict) -> dict:
    from . import aml_monitor
    flt = {"status": "open", "page_size": _limit(args, 5, 10)}
    pat = _opt_choice(args, "pattern", aml_monitor.PATTERNS)
    if pat:
        flt["pattern"] = pat
    if args.get("user_id"):
        flt["user_id"] = _id(args, "user_id")
    res = aml_monitor.list_findings(conn, flt, p.bank)
    if not res["total"]:
        return {"intent": "findings", "status": "success", "blocks": [rules_engine._text("No open AML finding matches."),
                {"type": "actions", "items": [rules_engine._link("Compliance", "#/compliance/findings")]}]}
    rows = [{"label": f"#{f['finding_id']} {f['user_id']}", "value": f["pattern"].replace("_", " "), "kind": "text",
             "note": f"{f['severity']} · {f['detected_at'][:10]} · {(f['evidence'].get('private') or {}).get('transactions') or len(f['evidence'].get('transactions', []))} tx"} for f in res["items"]]
    return {"intent": "findings", "status": "alert" if any(f["severity"] == "high" for f in res["items"]) else None, "blocks": [
        rules_engine._text("{n} open AML findings. A finding is a lead to investigate, not proof:", n=res["total"]),
        {"type": "facts", "rows": rows},
        {"type": "actions", "items": [rules_engine._link("Compliance", "#/compliance/findings")]}]}


def t_my_verification(conn, p: Principal, args: dict, cfg=None) -> dict:
    from . import kyc
    v = kyc.customer_view(conn, p.user_id, cfg)
    c = v["case"]
    if c is None:
        return {"intent": "my_verification", "status": None, "blocks": [
            rules_engine._text("You have not started your identity verification yet."),
            {"type": "actions", "items": [rules_engine._link("Verify my identity", "#/verification")]}]}
    shown = "IN_REVIEW" if c["status"] == "NEEDS_REVIEW" else c["status"]
    rows = [{"label": "Status", "value": shown, "kind": "text"}]
    if c.get("expires_at"):
        rows.append({"label": "Valid until", "value": c["expires_at"][:10], "kind": "text"})
    blocks = [rules_engine._text("Your verification:"), {"type": "facts", "rows": rows}]
    if c.get("info_request"):
        blocks.append(rules_engine._text("Your bank asks: {m}", m=c["info_request"]))
    if c.get("missing"):
        blocks.append(rules_engine._text("Still missing: {m}", m=", ".join(c["missing"])))
    blocks.append({"type": "actions", "items": [rules_engine._link("Open my verification", "#/verification")]})
    return {"intent": "my_verification", "status": "success" if shown == "VERIFIED" else None, "blocks": blocks}


# ------------------------------------------------------------------ registry

@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    params: dict
    fn: object
    allowed: object         # Principal -> bool
    needs_cfg: bool = False


def _obj(props: dict, required=()) -> dict:
    return {"type": "object", "properties": props, "required": list(required), "additionalProperties": False}


_STAFF_READ = lambda p: p.kind == "staff" and p.can("data:read")            # noqa: E731
_STAFF_WORK = lambda p: p.kind == "staff" and p.can("alerts:work")          # noqa: E731
_CUSTOMER = lambda p: p.kind == "customer"                                  # noqa: E731
_COMPANY = lambda p: p.kind == "customer" and p.user_type == "ORG"          # noqa: E731
_STAFF_INV = lambda p: p.kind == "staff" and p.can("investigation:read")    # noqa: E731

TOOLS: dict[str, Tool] = {t.name: t for t in [
    Tool("get_transaction", "Details, risk score and fired detection rules of one transaction the user can access.",
         _obj({"transaction_id": {"type": "string"}}, ["transaction_id"]), t_get_transaction, _STAFF_READ),
    Tool("get_user", "Profile indicators and open alerts of one platform user (bank customer) the staff member can access.",
         _obj({"user_id": {"type": "string"}}, ["user_id"]), t_get_user, _STAFF_READ),
    Tool("open_alerts", "Counts of open alerts by severity and the most urgent ones, within the staff member's scope.",
         _obj({}), t_open_alerts, _STAFF_READ),
    Tool("my_assigned_alerts", "Open alerts assigned to the current staff member.",
         _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 10}}), t_my_assigned_alerts, _STAFF_WORK),
    Tool("search_transactions", "Count and latest transactions matching filters, within the staff member's scope.",
         _obj({"status": {"type": "string", "enum": list(TX_STATUSES)},
               "risk_level": {"type": "string", "enum": list(RISK_LEVELS)},
               "user_id": {"type": "string"}, "date_from": {"type": "string", "description": "YYYY-MM-DD"},
               "date_to": {"type": "string", "description": "YYYY-MM-DD"}, "min_amount_dzd": {"type": "number"},
               "limit": {"type": "integer", "minimum": 1, "maximum": 10}}), t_search_transactions, _STAFF_READ),
    Tool("detection_rules", "Active detection rules, their weights and thresholds; or one rule by name.",
         _obj({"rule": {"type": "string", "description": "optional rule name or code"}}), t_detection_rules, _STAFF_READ),
    Tool("check_amount", "Which configured amount thresholds a DZD amount reaches.",
         _obj({"amount_dzd": {"type": "number"}}, ["amount_dzd"]), t_check_amount, _STAFF_READ),
    Tool("customer_compliance", "KYC/KYB verification, screening status, automated customer risk with its drivers, reviewer's risk and open AML findings of one customer.",
         _obj({"user_id": {"type": "string"}}, ["user_id"]), t_customer_compliance, _STAFF_INV),
    Tool("compliance_overview", "Counts of verifications to review, screening matches to review, open AML findings and the customer risk distribution.",
         _obj({}), t_compliance_overview, _STAFF_INV),
    Tool("aml_findings", "Open AML monitoring findings (account-level patterns with evidence), optionally by pattern or customer.",
         _obj({"pattern": {"type": "string", "enum": ["fan_in", "fan_out", "pass_through", "layering_chain", "structuring_multi_day",
                                                      "high_risk_counterparty", "profile_inconsistency"]},
               "user_id": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 10}}), t_aml_findings, _STAFF_INV),
    Tool("my_verification", "The signed-in customer's own identity verification (KYC or KYB) status and what is missing.",
         _obj({}), t_my_verification, _CUSTOMER, needs_cfg=True),
    Tool("my_summary", "The signed-in customer's own payment totals (sent, received, on hold, declined).",
         _obj({}), t_my_summary, _CUSTOMER),
    Tool("my_payments", "The signed-in customer's own latest payments, optionally filtered.",
         _obj({"direction": {"type": "string", "enum": ["sent", "received"]},
               "status": {"type": "string", "enum": list(TX_STATUSES)},
               "limit": {"type": "integer", "minimum": 1, "maximum": 10}}), t_my_payments, _CUSTOMER),
    Tool("my_payment", "One of the signed-in customer's own payments by reference.",
         _obj({"reference": {"type": "string"}}, ["reference"]), t_my_payment, _CUSTOMER),
    Tool("my_limits", "The signed-in customer's daily payment limits and what is left today.",
         _obj({}), t_my_limits, _CUSTOMER, needs_cfg=True),
    Tool("my_payment_requests", "The signed-in company's own merchant payment requests (QR) and their status.",
         _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 10}}), t_my_payment_requests, _COMPANY, needs_cfg=True),
]}


def available(p: Principal) -> list[Tool]:
    return [t for t in TOOLS.values() if t.allowed(p)]


def run(conn, p: Principal, name: str, args, cfg) -> dict:
    """Execute a tool for this principal. Raises PermissionError / ToolArgError / KeyError."""
    tool = TOOLS.get(name)
    if tool is None:
        raise KeyError(name)
    if not tool.allowed(p):
        raise PermissionError(name)
    if not isinstance(args, dict):
        raise ToolArgError("arguments must be an object")
    unknown = set(args) - set(tool.params["properties"])
    if unknown:
        raise ToolArgError("unknown arguments: " + ", ".join(sorted(unknown)))
    return tool.fn(conn, p, args, cfg=cfg) if tool.needs_cfg else tool.fn(conn, p, args)
